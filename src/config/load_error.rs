//! Readable config load errors.
//!
//! The YAML parser's own message named neither the file nor the text at
//! fault, and for a misspelt key listed every valid one on a single line:
//!
//! ```text
//! proxy: unknown field `bogus_key`, expected one of `enabled`, `listen`, … at line 3 column 3
//! ```
//!
//! Now the message names the file, the line and column, shows the line, and
//! for an unknown key suggests the closest valid one:
//!
//! ```text
//! C:\Users\me\.bunker\config.yaml, line 12, column 5: unknown key `max_conections` in proxy.security
//!
//!    12 |     max_conections: 10
//!       |     ^
//!
//! Did you mean `max_connections`?
//! Valid keys in proxy.security: block_private_ips, blocked_hosts, allowed_ports,
//! allowed_source_ips, rate_limit, max_connections, max_connections_per_client,
//! max_connections_per_local_client, and 6 more     (one line)
//! ```

use std::fmt;
use std::path::Path;

/// Valid keys listed in full up to this many; past it, the first few and a count.
const KEYS_LISTED: usize = 8;

/// A config file that could not be read or parsed. Its `Display` is the
/// whole message, ready to print.
#[derive(Debug)]
pub struct ConfigLoadError {
    message: String,
}

impl fmt::Display for ConfigLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigLoadError {}

impl ConfigLoadError {
    /// The file could not be read at all.
    pub fn unreadable(file: &Path, error: &std::io::Error) -> Self {
        ConfigLoadError {
            message: format!("cannot read config file {}: {error}", file.display()),
        }
    }

    /// The file was read, but its YAML does not make a valid config.
    pub fn parse(file: &Path, content: &str, error: &serde_yaml_ng::Error) -> Self {
        ConfigLoadError {
            message: describe(&file.display().to_string(), content, error),
        }
    }
}

/// The parser's error, said readably: where, what, and the fix if we know it.
fn describe(file: &str, content: &str, error: &serde_yaml_ng::Error) -> String {
    let raw = error.to_string();
    let location = error.location().map(|l| (l.line(), l.column()));
    // The parser appends " at line L column C"; we say it up front instead.
    let what = match location {
        Some((line, column)) => raw.replacen(&format!(" at line {line} column {column}"), "", 1),
        None => raw,
    };
    let (headline, hints) = match parse_unknown_field(&what) {
        Some(unknown) => explain_unknown_field(&unknown),
        None => (what, Vec::new()),
    };

    let mut out = match location {
        Some((line, column)) => format!("{file}, line {line}, column {column}: {headline}"),
        None => format!("{file}: {headline}"),
    };
    if let Some((line, column)) = location {
        if let Some(text) = content.lines().nth(line.saturating_sub(1)) {
            let number = line.to_string();
            let pad = " ".repeat(number.len());
            let caret = " ".repeat(column.saturating_sub(1));
            out.push_str(&format!("\n\n  {number} | {text}\n  {pad} | {caret}^"));
        }
    }
    if !hints.is_empty() {
        out.push('\n');
        for hint in hints {
            out.push('\n');
            out.push_str(&hint);
        }
    }
    out
}

/// What the parser said about a key it does not know.
#[derive(Debug, PartialEq)]
struct UnknownField {
    /// Where the key is, e.g. `proxy.security`; empty at the top level.
    path: String,
    key: String,
    /// The keys valid there.
    expected: Vec<String>,
}

/// Pick apart serde's "unknown field" message, with the parser's path in
/// front: ``proxy.security: unknown field `x`, expected one of `a`, `b` ``
/// (or ``expected `a` ``, or ``there are no fields``).
fn parse_unknown_field(message: &str) -> Option<UnknownField> {
    const MARK: &str = "unknown field `";
    let at = message.find(MARK)?;
    let path = message[..at].trim_end().trim_end_matches(':').to_string();
    let rest = &message[at + MARK.len()..];
    let end = rest.find('`')?;
    let key = rest[..end].to_string();
    let expected = rest[end + 1..]
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect();
    Some(UnknownField {
        path,
        key,
        expected,
    })
}

/// The headline and the hints for an unknown key.
fn explain_unknown_field(unknown: &UnknownField) -> (String, Vec<String>) {
    let place = if unknown.path.is_empty() {
        "at the top level".to_string()
    } else {
        format!("in {}", unknown.path)
    };
    let headline = format!("unknown key `{}` {place}", unknown.key);
    let mut hints = Vec::new();
    if let Some(best) = closest(&unknown.key, &unknown.expected) {
        hints.push(format!("Did you mean `{best}`?"));
    }
    if !unknown.expected.is_empty() {
        let shown: Vec<&str> = unknown
            .expected
            .iter()
            .take(KEYS_LISTED)
            .map(String::as_str)
            .collect();
        let more = unknown.expected.len() - shown.len();
        let mut list = shown.join(", ");
        if more > 0 {
            list.push_str(&format!(", and {more} more"));
        }
        hints.push(format!("Valid keys {place}: {list}"));
    }
    (headline, hints)
}

/// The candidate closest to `word`, if it is close enough to be a likely
/// typo: within a third of the word's length in edits (at least one).
fn closest<'a>(word: &str, candidates: &'a [String]) -> Option<&'a str> {
    let word = word.to_ascii_lowercase();
    let allowed = (word.chars().count() / 3).max(1);
    candidates
        .iter()
        .map(|c| (edit_distance(&word, &c.to_ascii_lowercase()), c))
        .filter(|(d, _)| *d <= allowed)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c.as_str())
}

/// Edits (insert, delete, substitute, or swap two neighbours) to turn `a`
/// into `b`: optimal string alignment distance.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    // d[i][j]: distance between the first i of a and the first j of b.
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn load_error(yaml: &str) -> String {
        let error = serde_yaml_ng::from_str::<Config>(yaml).unwrap_err();
        ConfigLoadError::parse(Path::new("C:\\cfg\\config.yaml"), yaml, &error).to_string()
    }

    #[test]
    fn edit_distance_counts_single_edits() {
        assert_eq!(edit_distance("max_connections", "max_connections"), 0);
        assert_eq!(edit_distance("max_conections", "max_connections"), 1);
        assert_eq!(edit_distance("lsiten", "listen"), 1); // swapped letters
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn only_a_close_key_is_suggested() {
        let keys: Vec<String> = ["blocked_hosts", "allowed_ports", "max_connections"]
            .map(String::from)
            .to_vec();
        assert_eq!(closest("blocked_host", &keys), Some("blocked_hosts"));
        assert_eq!(closest("Allowed_Port", &keys), Some("allowed_ports"));
        assert_eq!(closest("bogus_key", &keys), None);
    }

    /// Regression: a misspelt key gave only the parser's message: no file,
    /// no line text, and every valid key on one line.
    #[test]
    fn a_misspelt_nested_key_gets_its_place_and_a_suggestion() {
        let yaml = "proxy:\n  listen: \"127.0.0.1:8080\"\n  security:\n    max_conections: 10\n";
        let message = load_error(yaml);
        let expected_head = "C:\\cfg\\config.yaml, line 4, column 5: \
                             unknown key `max_conections` in proxy.security\n\n\
                             \x20 4 |     max_conections: 10\n\
                             \x20   |     ^\n\n\
                             Did you mean `max_connections`?\n\
                             Valid keys in proxy.security: ";
        assert!(
            message.starts_with(expected_head),
            "unexpected message:\n{message}"
        );
        // A long list is cut short.
        assert!(message.ends_with(" more"), "{message}");
        assert!(!message.contains("unknown field"), "{message}");
    }

    #[test]
    fn an_unknown_top_level_key_with_no_close_match() {
        let message = load_error("proxy:\n  enabled: true\nbogus_key: 1\n");
        assert!(message.starts_with(
            "C:\\cfg\\config.yaml, line 3, column 1: unknown key `bogus_key` at the top level"
        ));
        assert!(
            message.contains("\n  3 | bogus_key: 1\n    | ^"),
            "{message}"
        );
        assert!(!message.contains("Did you mean"), "{message}");
        assert!(
            message.contains("Valid keys at the top level: proxy, dns, logging, app"),
            "{message}"
        );
    }

    #[test]
    fn other_errors_keep_the_parser_message_with_the_place() {
        let yaml = "proxy:\n  security:\n    max_connections: lots\n";
        let message = load_error(yaml);
        assert!(
            message.starts_with("C:\\cfg\\config.yaml, line 3, column 22: "),
            "{message}"
        );
        assert!(message.contains("invalid type"), "{message}");
        assert!(
            message.contains("\n  3 |     max_connections: lots\n"),
            "{message}"
        );
    }

    #[test]
    fn the_parsers_message_is_picked_apart() {
        assert_eq!(
            parse_unknown_field("dns.cache: unknown field `ttl`, expected `enabled` or `max`"),
            Some(UnknownField {
                path: "dns.cache".into(),
                key: "ttl".into(),
                expected: vec!["enabled".into(), "max".into()],
            })
        );
        assert_eq!(parse_unknown_field("invalid type: string"), None);
    }
}
