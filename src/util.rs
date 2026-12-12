//! Small helpers shared across modules.

/// A random lowercase alphanumeric token, prefixed so it is easy to grep.
pub fn token(prefix: &str, len: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut s = String::with_capacity(prefix.len() + len);
    s.push_str(prefix);
    for _ in 0..len {
        s.push(CHARS[fastrand::usize(..CHARS.len())] as char);
    }
    s
}

/// A random number with exactly `digits` digits (no leading zero).
pub fn number(digits: u32) -> u64 {
    let lo = 10u64.pow(digits - 1);
    let hi = 10u64.pow(digits) - 1;
    fastrand::u64(lo..=hi)
}

/// Mask a secret so it can be printed: keeps a short prefix and suffix.
pub fn mask(secret: &str) -> String {
    match mask_parts(secret) {
        Some((start, end)) => format!("{start}…{end}"),
        None => "*".repeat(secret.chars().count().max(4)),
    }
}

/// The start and end that [`mask`] leaves visible, or `None` when the whole
/// value is hidden.
pub fn mask_parts(secret: &str) -> Option<(String, String)> {
    let chars: Vec<char> = secret.chars().collect();
    let n = chars.len();
    if n <= 8 {
        return None;
    }
    let keep_start = (n / 6).clamp(2, 8);
    let keep_end = 4.min(n / 8).max(2);
    Some((
        chars[..keep_start].iter().collect(),
        chars[n - keep_end..].iter().collect(),
    ))
}

/// Escape a literal for a POSIX extended regular expression (`grep -E`).
pub fn ere_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if ".[]{}()\\*+?^$|".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Quote a string for a POSIX shell.
pub fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@,+%".contains(c))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Truncate to at most `max` characters (on a char boundary), adding `…`.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

/// A one-line excerpt of `body` around byte offset `pos`.
pub fn excerpt_around(body: &str, pos: usize, radius: usize) -> String {
    let start = floor_char_boundary(body, pos.saturating_sub(radius));
    let end = floor_char_boundary(body, (pos + radius).min(body.len()));
    let mut s: String = body[start..end]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let prefix = if start > 0 { "…" } else { "" };
    let suffix = if end < body.len() { "…" } else { "" };
    format!("{prefix}{s}{suffix}")
}

pub fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// 1-based line number of byte offset `pos` in `s`.
pub fn line_of(s: &str, pos: usize) -> usize {
    s[..floor_char_boundary(s, pos)].matches('\n').count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_hides_middle() {
        let m = mask("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
        assert!(m.starts_with("ghp_ab"));
        assert!(m.ends_with("789"));
        assert!(!m.contains("klmnop"));
        assert_eq!(mask("short"), "*****");
    }

    #[test]
    fn shell_quoting() {
        assert_eq!(shell_quote("abc"), "abc");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn tokens_are_unique_and_prefixed() {
        let a = token("msx", 10);
        let b = token("msx", 10);
        assert_ne!(a, b);
        assert!(a.starts_with("msx") && a.len() == 13);
        let n = number(9);
        assert!((100_000_000..=999_999_999).contains(&n));
    }

    #[test]
    fn excerpt_and_lines() {
        let body = "line1\nline2 secret here\nline3";
        assert_eq!(line_of(body, body.find("secret").unwrap()), 2);
        let ex = excerpt_around(body, body.find("secret").unwrap(), 6);
        assert!(ex.contains("secret"));
        assert_eq!(truncate("héllo", 2), "hé…");
    }
}
