//! Minimal robots.txt support (`--respect-robots`).

#[derive(Debug, Clone, Default)]
pub struct Robots {
    /// (allow, pattern)
    rules: Vec<(bool, String)>,
}

impl Robots {
    /// Parse the groups that apply to `*` or to `msscan`.
    pub fn parse(txt: &str) -> Self {
        let mut rules = Vec::new();
        let mut specific = Vec::new();
        let mut agents: Vec<String> = Vec::new();
        let mut in_rules = false;
        for line in txt.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            match k.as_str() {
                "user-agent" => {
                    if in_rules {
                        agents.clear();
                        in_rules = false;
                    }
                    agents.push(v.to_ascii_lowercase());
                }
                "allow" | "disallow" => {
                    in_rules = true;
                    if v.is_empty() {
                        continue;
                    }
                    let rule = (k == "allow", v.to_string());
                    if agents.iter().any(|a| a == "msscan") {
                        specific.push(rule);
                    } else if agents.iter().any(|a| a == "*") {
                        rules.push(rule);
                    }
                }
                _ => {}
            }
        }
        Robots {
            rules: if specific.is_empty() { rules } else { specific },
        }
    }

    /// Longest matching rule wins; ties go to `Allow`.
    pub fn allowed(&self, path_and_query: &str) -> bool {
        let mut best: Option<(usize, bool)> = None;
        for (allow, pat) in &self.rules {
            if matches(pat, path_and_query) {
                let len = pat.len();
                best = match best {
                    Some((l, a)) if l > len || (l == len && a) => Some((l, a)),
                    _ => Some((len, *allow)),
                };
            }
        }
        best.map(|(_, a)| a).unwrap_or(true)
    }
}

fn matches(pattern: &str, path: &str) -> bool {
    let anchored = pattern.ends_with('$');
    let pattern = pattern.trim_end_matches('$');
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            if !path.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if let Some(found) = path[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    !anchored || pos == path.len() || parts.last().is_some_and(|p| p.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots_rules() {
        let r = Robots::parse(
            "User-agent: googlebot\nDisallow: /\n\nUser-agent: *\nDisallow: /admin\nDisallow: /*.pdf$\nAllow: /admin/public\n",
        );
        assert!(r.allowed("/"));
        assert!(!r.allowed("/admin/users"));
        assert!(r.allowed("/admin/public/x"));
        assert!(!r.allowed("/files/a.pdf"));
        assert!(r.allowed("/files/a.pdf?x=1"));
    }

    #[test]
    fn specific_group_wins() {
        let r =
            Robots::parse("User-agent: *\nDisallow: /\nUser-agent: msscan\nDisallow: /private\n");
        assert!(r.allowed("/public"));
        assert!(!r.allowed("/private"));
    }

    #[test]
    fn empty_allows_all() {
        assert!(Robots::parse("").allowed("/anything"));
        assert!(Robots::parse("User-agent: *\nDisallow:\n").allowed("/x"));
    }
}
