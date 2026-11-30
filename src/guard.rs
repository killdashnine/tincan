//! Content guards (docs/design.md section 8).
//!
//! Outbound text that looks like a secret, payment data, or one of the
//! engagement's deny-terms is *refused*, never silently edited: the agent is
//! told which rule fired and rewrites, or the human decides. Inbound text is
//! stripped of characters that hide or reorder what a reader sees.

/// Why an outbound message was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    /// Where it starts (byte offset), for the agent to find it.
    pub at: usize,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at byte {}", self.rule, self.at)
    }
}

const TOKEN_PREFIXES: &[(&str, usize, &str)] = &[
    ("sk-ant-", 20, "Anthropic API key"),
    ("sk-proj-", 20, "OpenAI API key"),
    ("ghp_", 30, "GitHub token"),
    ("gho_", 30, "GitHub token"),
    ("ghs_", 30, "GitHub token"),
    ("ghu_", 30, "GitHub token"),
    ("github_pat_", 30, "GitHub token"),
    ("glpat-", 20, "GitLab token"),
    ("xoxb-", 20, "Slack token"),
    ("xoxp-", 20, "Slack token"),
    ("xapp-", 20, "Slack token"),
    ("hf_", 30, "Hugging Face token"),
    ("AKIA", 16, "AWS access key"),
    ("ASIA", 16, "AWS access key"),
    ("AIza", 30, "Google API key"),
];

const ASSIGNMENT_NAMES: &[&str] =
    &["password", "passwd", "pwd", "secret", "api_key", "apikey", "access_token", "auth_token", "client_secret", "private_key"];

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+' | '=')
}

/// Words: maximal runs of token characters, with their byte offsets.
fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut start = None;
    let mut out = Vec::new();
    for (i, c) in text.char_indices() {
        match (start, token_char(c)) {
            (None, true) => start = Some(i),
            (Some(s), false) => {
                out.push((s, &text[s..i]));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        out.push((s, &text[s..]));
    }
    out.into_iter()
}

fn luhn(digits: &[u32]) -> bool {
    let sum: u32 =
        digits.iter().rev().enumerate().map(|(i, &d)| if i % 2 == 1 { if d * 2 > 9 { d * 2 - 9 } else { d * 2 } } else { d }).sum();
    sum.is_multiple_of(10)
}

/// Payment card numbers: 13-19 digits, spaces or dashes allowed between
/// groups, Luhn-valid, not all one digit.
fn cards(text: &str, findings: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        let start = i;
        let mut digits = Vec::new();
        let mut j = i;
        while j < bytes.len() && digits.len() < 19 {
            match bytes[j] {
                b'0'..=b'9' => digits.push(u32::from(bytes[j] - b'0')),
                b' ' | b'-' if j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() && !digits.is_empty() => {}
                _ => break,
            }
            j += 1;
        }
        let followed_by_digit = j < bytes.len() && bytes[j].is_ascii_digit();
        if (13..=19).contains(&digits.len()) && !followed_by_digit && luhn(&digits) && digits.iter().any(|&d| d != digits[0]) {
            findings.push(Finding { rule: "payment card number", at: start });
            i = j;
        } else {
            i += 1;
        }
    }
}

/// IBANs as printed: one uppercase block, or groups of four separated by
/// single spaces (last group 1-4), 15-34 characters, ISO 13616 mod-97 valid.
fn ibans(text: &str, findings: &mut Vec<Finding>) {
    let bytes = text.as_bytes();
    let upper_alnum = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    for start in 0..bytes.len() {
        if start > 0 && bytes[start - 1].is_ascii_alphanumeric() {
            continue;
        }
        let head = &bytes[start..];
        if head.len() < 15
            || !head[0].is_ascii_uppercase()
            || !head[1].is_ascii_uppercase()
            || !head[2].is_ascii_digit()
            || !head[3].is_ascii_digit()
        {
            continue;
        }
        let block = head.iter().take_while(|&&b| upper_alnum(b)).count();
        let mut compact: Vec<u8> = Vec::new();
        if block >= 15 {
            if head.get(block).is_some_and(|b| b.is_ascii_alphanumeric()) {
                continue;
            }
            compact.extend_from_slice(&head[..block]);
        } else if block == 4 {
            let mut k = 0;
            loop {
                let group = head[k..].iter().take_while(|&&b| upper_alnum(b)).count();
                if group == 0 || group > 4 || head.get(k + group).is_some_and(|b| b.is_ascii_alphanumeric()) {
                    break;
                }
                compact.extend_from_slice(&head[k..k + group]);
                k += group;
                if group < 4 || head.get(k) != Some(&b' ') || !head.get(k + 1).is_some_and(|&b| upper_alnum(b)) {
                    break;
                }
                k += 1;
            }
        }
        if !(15..=34).contains(&compact.len()) {
            continue;
        }
        let mut rem: u64 = 0;
        for &c in compact[4..].iter().chain(&compact[..4]) {
            let v = if c.is_ascii_digit() { u64::from(c - b'0') } else { u64::from(c - b'A') + 10 };
            rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
        }
        if rem == 1 {
            findings.push(Finding { rule: "IBAN", at: start });
        }
    }
}

/// Checks outbound `text`. `deny_terms` match case-insensitively anywhere.
pub fn check_outbound(text: &str, deny_terms: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(at) = text.find("-----BEGIN ").filter(|&i| text[i..].lines().next().is_some_and(|l| l.contains("PRIVATE KEY"))) {
        findings.push(Finding { rule: "private key block", at });
    }
    for (prefix, min_rest, rule) in TOKEN_PREFIXES {
        let mut from = 0;
        while let Some(pos) = text[from..].find(prefix) {
            let at = from + pos;
            from = at + prefix.len();
            if at > 0 && text.as_bytes()[at - 1].is_ascii_alphanumeric() {
                continue;
            }
            let rest = text[from..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').count();
            if rest >= *min_rest {
                findings.push(Finding { rule, at });
            }
        }
    }
    for (at, word) in words(text) {
        if let Some((head, payload)) = word.split_once("eyJ").and_then(|(h, rest)| h.is_empty().then_some(("", rest))) {
            let _ = head;
            if payload.matches('.').count() == 2 && payload.len() > 40 {
                findings.push(Finding { rule: "JSON web token", at });
            }
        }
    }
    // name=value / name: value assignments of secrets, excluding references
    // like $VAR, env lookups and empty values.
    let lower = text.to_ascii_lowercase();
    for name in ASSIGNMENT_NAMES {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(name) {
            let at = from + pos;
            from = at + name.len();
            let before_ok = at == 0 || !(lower.as_bytes()[at - 1].is_ascii_alphanumeric() || lower.as_bytes()[at - 1] == b'_');
            let rest = &text[from..];
            let rest_trim = rest.trim_start_matches(['"', '\'']).trim_start();
            let Some(value) = rest_trim.strip_prefix('=').or_else(|| rest_trim.strip_prefix(':')) else { continue };
            let value = value.trim_start().trim_start_matches(['"', '\'']);
            let value: String = value.chars().take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';')).collect();
            let reference =
                value.is_empty() || value.starts_with('$') || value.starts_with('<') || value.contains('(') || value.starts_with("env");
            if before_ok && !reference && value.len() >= 6 {
                findings.push(Finding { rule: "secret assignment", at });
            }
        }
    }
    // scheme://user:password@host
    let mut from = 0;
    while let Some(pos) = text[from..].find("://") {
        let at = from + pos + 3;
        from = at;
        let authority: String = text[at..].chars().take_while(|c| !c.is_whitespace() && *c != '/').collect();
        if authority.rsplit_once('@').is_some_and(|(userinfo, _)| userinfo.split_once(':').is_some_and(|(_, p)| !p.is_empty())) {
            findings.push(Finding { rule: "credentials in URL", at });
        }
    }
    cards(text, &mut findings);
    ibans(text, &mut findings);
    for term in deny_terms.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        if let Some(at) = lower.find(&term.to_lowercase()) {
            findings.push(Finding { rule: "deny-term", at });
        }
    }
    findings.sort_by_key(|f| f.at);
    findings.dedup();
    findings
}

/// Removes characters that hide or reorder text: controls other than newline
/// and tab, zero-width and bidirectional formatting characters, and Unicode
/// tag characters.
pub fn sanitize_inbound(text: &str) -> String {
    text.chars()
        .filter(|&c| {
            if c == '\n' || c == '\t' {
                return true;
            }
            !c.is_control()
                && !matches!(c as u32,
                    0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x180B..=0x180F | 0x200B..=0x200F | 0x2028..=0x202E
                    | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF9..=0xFFFB | 0xE0000..=0xE007F | 0xE0100..=0xE01EF)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Vec<&'static str> {
        check_outbound(text, &[]).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn clean_text_passes() {
        let text = "Which webhook payload version do you emit? We see v2 on /api/hooks and retries every 30 s.\n\
                    password = $DB_PASSWORD is read from env; see config.password() and the 2024-01-15 deploy.";
        assert_eq!(check_outbound(text, &[]), vec![]);
    }

    #[test]
    fn finds_secrets() {
        assert_eq!(rules("key: -----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn..."), vec!["private key block"]);
        assert_eq!(rules("export AWS=AKIAIOSFODNN7EXAMPLE now"), vec!["AWS access key"]);
        assert_eq!(rules("token ghp_abcdefghijklmnopqrstuvwxyz0123456789"), vec!["GitHub token"]);
        assert_eq!(rules("use sk-ant-api03-abcdefghijklmnopqrstuvwx"), vec!["Anthropic API key"]);
        assert_eq!(rules("password=hunter2hunter2"), vec!["secret assignment"]);
        assert_eq!(rules("\"client_secret\": \"s3cr3tvalue\""), vec!["secret assignment"]);
        assert_eq!(rules("db at postgres://app:pa55word@db.internal/x"), vec!["credentials in URL"]);
        assert!(
            rules("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")
                .contains(&"JSON web token")
        );
    }

    #[test]
    fn payment_data() {
        // Standard test card numbers (Luhn-valid).
        assert_eq!(rules("card 4111 1111 1111 1111 exp 12/30"), vec!["payment card number"]);
        assert_eq!(rules("5555-5555-5555-4444"), vec!["payment card number"]);
        assert_eq!(rules("order 4111111111111112"), Vec::<&str>::new());
        // Example IBAN from ISO 13616 documentation material.
        assert_eq!(rules("pay to GB82 WEST 1234 5698 7654 32 please"), vec!["IBAN"]);
        assert_eq!(rules("GB82WEST12345698765433"), Vec::<&str>::new());
    }

    #[test]
    fn deny_terms_case_insensitive() {
        let terms = vec!["Example Corp".to_owned(), "  ".to_owned()];
        let f = check_outbound("as we did for EXAMPLE CORP last year", &terms);
        assert_eq!(f, vec![Finding { rule: "deny-term", at: 14 }]);
    }

    #[test]
    fn sanitize_strips_hidden_characters() {
        let hidden = "ok\u{200B}\u{202E}gnp.exe\u{E0041}\u{0007}\nnext\tline";
        assert_eq!(sanitize_inbound(hidden), "okgnp.exe\nnext\tline");
    }
}
