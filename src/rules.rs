use regex::Regex;

/// A named pattern that recognises one kind of credential.
pub struct Rule {
    pub id: &'static str,
    pub description: &'static str,
    pub regex: Regex,
}

/// One suspected secret inside a line of text.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule: &'static str,
    /// 1-based column of the first character of the match.
    pub column: usize,
    pub text: String,
}

const PATTERNS: &[(&str, &str, &str)] = &[
    ("aws-access-key", "AWS access key id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", "GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    ("github-fine-grained", "GitHub fine-grained token", r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"),
    ("slack-token", "Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("stripe-live-key", "Stripe live secret key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b"),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("anthropic-key", "Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b"),
    ("openai-key", "OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
];

pub fn builtin_rules() -> Vec<Rule> {
    PATTERNS
        .iter()
        .map(|(id, description, pattern)| Rule {
            id,
            description,
            regex: Regex::new(pattern).expect("built-in pattern must compile"),
        })
        .collect()
}

/// Run every rule against one line. Overlapping hits from more specific
/// rules win: an Anthropic key is not reported a second time as OpenAI.
pub fn scan_line(rules: &[Rule], line: &str) -> Vec<Hit> {
    let mut hits: Vec<(usize, usize, Hit)> = Vec::new();
    for rule in rules {
        for m in rule.regex.find_iter(line) {
            let overlaps = hits.iter().any(|(s, e, _)| m.start() < *e && *s < m.end());
            if !overlaps {
                hits.push((
                    m.start(),
                    m.end(),
                    Hit { rule: rule.id, column: m.start() + 1, text: m.as_str().to_string() },
                ));
            }
        }
    }
    for (col, value) in crate::entropy::generic_secrets(line) {
        let (start, end) = (col - 1, col - 1 + value.len());
        if !hits.iter().any(|(s, e, _)| start < *e && *s < end) {
            hits.push((start, end, Hit { rule: "generic-secret", column: col, text: value }));
        }
    }
    hits.sort_by_key(|(s, _, _)| *s);
    hits.into_iter().map(|(_, _, h)| h).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    // Fake credentials are assembled at runtime so that no string in this
    // repository looks like a real secret to scanners or push protection.
    pub fn fake(prefix: &str, body_char: char, len: usize) -> String {
        format!("{prefix}{}", body_char.to_string().repeat(len))
    }

    fn ids(line: &str) -> Vec<&'static str> {
        scan_line(&builtin_rules(), line).into_iter().map(|h| h.rule).collect()
    }

    #[test]
    fn detects_aws_key() {
        let line = format!("aws_key = {}", fake(&["AK", "IA"].concat(), 'Q', 16));
        assert_eq!(ids(&line), vec!["aws-access-key"]);
    }

    #[test]
    fn detects_github_token() {
        let line = format!("token: {}", fake(&["gh", "p_"].concat(), 'a', 36));
        assert_eq!(ids(&line), vec!["github-token"]);
    }

    #[test]
    fn anthropic_key_is_not_double_reported() {
        let line = format!("KEY={}", fake(&["sk-", "ant-"].concat(), 'b', 40));
        assert_eq!(ids(&line), vec!["anthropic-key"]);
    }

    #[test]
    fn detects_private_key_header() {
        let line = ["-----BEGIN ", "RSA PRIVATE", " KEY-----"].concat();
        assert_eq!(ids(&line), vec!["private-key"]);
    }

    #[test]
    fn reports_column() {
        let line = format!("  x {}", fake(&["AK", "IA"].concat(), 'Z', 16));
        let hits = scan_line(&builtin_rules(), &line);
        assert_eq!(hits[0].column, 5);
    }

    #[test]
    fn ignores_ordinary_text() {
        assert!(ids("let skeleton = build_akia_parser(); // sk-short").is_empty());
    }
}
